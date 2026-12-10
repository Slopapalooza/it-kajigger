-- Billing: products, tax rates, invoices, payments, recurring invoices, and Stripe bookkeeping.
-- The invoice/payment model is adapted from ITFlow (https://github.com/itflow-org/itflow), AGPL-3.0.
-- Money is numeric(12,2) in the invoice currency; quantities allow three decimals (hours).

create table tax_rates (
    id          bigint generated always as identity primary key,
    name        text not null,
    percent     numeric(6, 3) not null check (percent >= 0 and percent <= 100),
    archived_at timestamptz,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);

create table products (
    id          bigint generated always as identity primary key,
    name        text not null,
    description text,
    category    text,
    unit        text,                                -- hour, each, month, user, device...
    unit_price  numeric(12, 2) not null default 0,
    taxable     boolean not null default true,
    tax_rate_id bigint references tax_rates(id) on delete set null,
    archived_at timestamptz,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);

alter table clients
    add column billing_email      citext,
    add column net_days           integer check (net_days between 0 and 365),   -- null = use the billing default
    add column tax_exempt         boolean not null default false,
    add column card_fee_exempt    boolean not null default false,
    add column stripe_customer_id text,
    -- Saved payment method used for autopay (a Stripe PaymentMethod id plus what to show for it).
    add column autopay_method_id  text,
    add column autopay_method     jsonb;                -- {type, brand, last4, funding, bank_name}

create table recurring_invoices (
    id         bigint generated always as identity primary key,
    client_id  bigint not null references clients(id) on delete cascade,
    name       text not null,
    frequency  text not null default 'monthly' check (frequency in ('weekly', 'monthly', 'quarterly', 'semiannual', 'annual')),
    next_run   date not null,
    last_run   date,
    net_days   integer check (net_days between 0 and 365),
    -- [{product_id?, description, quantity, unit_price, tax_rate_id?}]
    items      jsonb not null default '[]',
    notes      text,
    auto_send  boolean not null default true,       -- email the invoice link when it is generated
    autopay    boolean not null default false,      -- charge the client's saved payment method
    enabled    boolean not null default true,
    created_by bigint references users(id) on delete set null,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);
create index recurring_invoices_due_idx on recurring_invoices (next_run) where enabled;

create sequence invoice_number_seq start 1001;

create table invoices (
    id            bigint generated always as identity primary key,
    number        bigint not null unique default nextval('invoice_number_seq'),
    prefix        text not null default 'INV-',
    client_id     bigint not null references clients(id) on delete restrict,
    status        text not null default 'draft' check (status in ('draft', 'sent', 'viewed', 'partial', 'paid', 'void')),
    issue_date    date not null default current_date,
    due_date      date not null default current_date,
    currency      text not null default 'usd',
    notes         text,                              -- printed on the invoice
    internal_note text,
    subtotal      numeric(12, 2) not null default 0,
    tax_total     numeric(12, 2) not null default 0,
    total         numeric(12, 2) not null default 0,
    amount_paid   numeric(12, 2) not null default 0,
    -- Unguessable key for the public "view and pay" link.
    public_key    text not null unique,
    recurring_id  bigint references recurring_invoices(id) on delete set null,
    sent_at       timestamptz,
    viewed_at     timestamptz,
    paid_at       timestamptz,
    voided_at     timestamptz,
    created_by    bigint references users(id) on delete set null,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now()
);
create index invoices_client_idx on invoices (client_id);
create index invoices_status_idx on invoices (status, due_date);

create table invoice_items (
    id          bigint generated always as identity primary key,
    invoice_id  bigint not null references invoices(id) on delete cascade,
    position    integer not null default 0,
    kind        text not null default 'item' check (kind in ('item', 'time')),
    product_id  bigint references products(id) on delete set null,
    ticket_id   bigint references tickets(id) on delete set null,   -- billed ticket time
    description text not null,
    quantity    numeric(12, 3) not null default 1,
    unit_price  numeric(12, 2) not null default 0,
    tax_rate_id bigint references tax_rates(id) on delete set null,
    tax_percent numeric(6, 3) not null default 0,    -- snapshot of the rate when the line was written
    amount      numeric(12, 2) not null default 0,   -- round(quantity * unit_price, 2)
    tax_amount  numeric(12, 2) not null default 0    -- round(amount * tax_percent / 100, 2)
);
create index invoice_items_invoice_idx on invoice_items (invoice_id, position);

-- A ticket's billable time is invoiced once.
alter table tickets add column invoice_id bigint references invoices(id) on delete set null;

create table payments (
    id                       bigint generated always as identity primary key,
    invoice_id               bigint not null references invoices(id) on delete restrict,
    client_id                bigint not null references clients(id) on delete restrict,
    amount                   numeric(12, 2) not null check (amount > 0),         -- applied to the invoice
    fee_amount               numeric(12, 2) not null default 0 check (fee_amount >= 0),  -- card fee collected on top
    refunded_amount          numeric(12, 2) not null default 0 check (refunded_amount >= 0),
    method                   text not null check (method in ('card', 'ach', 'check', 'cash', 'bank_transfer', 'other')),
    status                   text not null default 'succeeded' check (status in ('pending', 'succeeded', 'failed', 'canceled')),
    source                   text not null default 'manual' check (source in ('manual', 'online', 'autopay')),
    reference                text,                   -- check number, transfer reference
    note                     text,
    paid_at                  timestamptz not null default now(),
    stripe_payment_intent_id text unique,
    stripe_charge_id         text,
    method_detail            jsonb,                  -- {brand, last4, funding, bank_name}
    failure_message          text,
    created_by               bigint references users(id) on delete set null,
    created_at               timestamptz not null default now(),
    updated_at               timestamptz not null default now()
);
create index payments_invoice_idx on payments (invoice_id);
create index payments_client_idx on payments (client_id, paid_at desc);

-- Processed Stripe webhook events (idempotency).
create table stripe_events (
    id          text primary key,
    type        text not null,
    received_at timestamptz not null default now()
);

-- Recompute an invoice's line amounts, totals, amount paid, and payment status.
create function recalc_invoice(inv bigint) returns void language plpgsql as $$
declare
    paid numeric(12, 2);
    tot  numeric(12, 2);
begin
    update invoice_items set amount = round(quantity * unit_price, 2),
        tax_amount = round(round(quantity * unit_price, 2) * tax_percent / 100, 2)
    where invoice_id = inv;
    select coalesce(sum(amount - refunded_amount), 0) into paid from payments where invoice_id = inv and status = 'succeeded';
    update invoices i set
        subtotal = coalesce((select sum(amount) from invoice_items where invoice_id = inv), 0),
        tax_total = coalesce((select sum(tax_amount) from invoice_items where invoice_id = inv), 0),
        total = coalesce((select sum(amount + tax_amount) from invoice_items where invoice_id = inv), 0),
        amount_paid = paid, updated_at = now()
    where i.id = inv returning total into tot;
    update invoices set
        status = case
            when status in ('draft', 'void') then status
            when tot > 0 and paid >= tot then 'paid'
            when paid > 0 then 'partial'
            when status in ('paid', 'partial') then case when viewed_at is not null then 'viewed' else 'sent' end
            else status end,
        paid_at = case when tot > 0 and paid >= tot then coalesce(paid_at, now()) else null end
    where id = inv;
end $$;
