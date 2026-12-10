-- Quotes (estimates a client accepts or declines, online or through a technician, and that become invoices) and
-- projects (a body of work made of tickets, with a due date and a budget).

create table projects (
    id            bigint generated always as identity primary key,
    client_id     bigint not null references clients(id) on delete cascade,
    name          text not null,
    description   text not null default '',
    status        text not null default 'planned' check (status in ('planned', 'active', 'on_hold', 'completed', 'canceled')),
    manager_id    bigint references users(id) on delete set null,
    starts_on     date,
    due_on        date,
    budget_hours  numeric(10, 2),
    budget_amount numeric(12, 2),
    completed_at  timestamptz,
    created_by    bigint references users(id) on delete set null,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now()
);
create index projects_client_idx on projects (client_id);
alter table tickets add column project_id bigint references projects(id) on delete set null;
create index tickets_project_idx on tickets (project_id) where project_id is not null;

create sequence quote_number_seq start 1001;

create table quotes (
    id               bigint generated always as identity primary key,
    number           bigint not null unique default nextval('quote_number_seq'),
    prefix           text not null default 'Q-',
    client_id        bigint not null references clients(id) on delete restrict,
    contact_id       bigint references contacts(id) on delete set null,
    title            text not null,
    status           text not null default 'draft' check (status in ('draft', 'sent', 'accepted', 'declined', 'invoiced')),
    issue_date       date not null default current_date,
    expires_on       date,
    currency         text not null default 'usd',
    intro            text,        -- printed above the lines
    terms            text,        -- printed below the lines
    internal_note    text,
    subtotal         numeric(12, 2) not null default 0,
    tax_total        numeric(12, 2) not null default 0,
    total            numeric(12, 2) not null default 0,
    public_key       text not null unique,
    sent_at          timestamptz,
    viewed_at        timestamptz,
    accepted_at      timestamptz,
    accepted_by      text,        -- the name typed when accepting
    accepted_ip      text,
    declined_at      timestamptz,
    decline_reason   text,
    invoice_id       bigint references invoices(id) on delete set null,
    project_id       bigint references projects(id) on delete set null,
    created_by       bigint references users(id) on delete set null,
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now()
);
create index quotes_client_idx on quotes (client_id);

create table quote_items (
    id          bigint generated always as identity primary key,
    quote_id    bigint not null references quotes(id) on delete cascade,
    position    integer not null default 0,
    product_id  bigint references products(id) on delete set null,
    description text not null,
    quantity    numeric(12, 3) not null default 1,
    unit_price  numeric(12, 2) not null default 0,
    tax_rate_id bigint references tax_rates(id) on delete set null,
    tax_percent numeric(6, 3) not null default 0,
    amount      numeric(12, 2) not null default 0,
    tax_amount  numeric(12, 2) not null default 0
);
create index quote_items_quote_idx on quote_items (quote_id, position);

alter table projects add column quote_id bigint references quotes(id) on delete set null;
alter table invoices add column quote_id bigint references quotes(id) on delete set null;

create function recalc_quote(q bigint) returns void language plpgsql as $$
begin
    update quote_items set amount = round(quantity * unit_price, 2),
        tax_amount = round(round(quantity * unit_price, 2) * tax_percent / 100, 2)
    where quote_id = q;
    update quotes set
        subtotal = coalesce((select sum(amount) from quote_items where quote_id = q), 0),
        tax_total = coalesce((select sum(tax_amount) from quote_items where quote_id = q), 0),
        total = coalesce((select sum(amount + tax_amount) from quote_items where quote_id = q), 0),
        updated_at = now()
    where id = q;
end $$;
