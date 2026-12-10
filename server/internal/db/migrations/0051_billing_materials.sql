-- Billing, part two: stocked parts, ticket materials (part orders), purchases with receipts, reply-level time
-- billing, and per-client automatic billing.

alter table products
    add column kind       text not null default 'service' check (kind in ('service', 'part')),
    add column sku        text,
    add column cost       numeric(12, 2),                -- what we usually pay for one
    add column is_stocked boolean not null default false, -- kept on the shelf; quantity on hand is tracked
    add column stock_qty  numeric(12, 3) not null default 0;

-- How the business pays its vendors (set up under billing settings), for purchase records.
create table purchase_payment_methods (
    id          bigint generated always as identity primary key,
    name        text not null,                          -- "Company Visa", "Operating account ACH", "Net 30 terms"
    kind        text not null default 'card' check (kind in ('card', 'ach', 'check', 'cash', 'terms', 'other')),
    last4       text,
    notes       text,
    archived_at timestamptz,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);

create sequence purchase_number_seq start 1001;

-- A purchase from a vendor: what was ordered, what it cost, how it was paid. Receipts are files attached with
-- entity_type 'purchase'.
create table purchases (
    id                bigint generated always as identity primary key,
    number            bigint not null unique default nextval('purchase_number_seq'),
    po_number         text not null,                    -- shown to the vendor; defaults to prefix + number
    vendor_id         bigint references vendors(id) on delete set null,
    vendor_name       text,                             -- free text when the vendor is not on file
    client_id         bigint references clients(id) on delete set null,   -- bought for this client, if any
    ticket_id         bigint references tickets(id) on delete set null,
    status            text not null default 'draft' check (status in ('draft', 'ordered', 'received', 'canceled')),
    order_date        date,
    expected_date     date,
    received_date     date,
    payment_method_id bigint references purchase_payment_methods(id) on delete set null,
    paid              boolean not null default false,
    paid_date         date,
    reference         text,                             -- the vendor's order or invoice number
    tracking          text,
    subtotal          numeric(12, 2) not null default 0,
    shipping          numeric(12, 2) not null default 0 check (shipping >= 0),
    tax               numeric(12, 2) not null default 0 check (tax >= 0),
    total             numeric(12, 2) not null default 0,
    notes             text,
    created_by        bigint references users(id) on delete set null,
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now()
);
create index purchases_vendor_idx on purchases (vendor_id);
create index purchases_client_idx on purchases (client_id);

create table purchase_items (
    id                 bigint generated always as identity primary key,
    purchase_id        bigint not null references purchases(id) on delete cascade,
    position           integer not null default 0,
    product_id         bigint references products(id) on delete set null,
    description        text not null,
    quantity           numeric(12, 3) not null default 1,
    unit_cost          numeric(12, 2) not null default 0,
    amount             numeric(12, 2) not null default 0,
    ticket_material_id bigint                          -- the part order this line fulfills (FK below)
);
create index purchase_items_purchase_idx on purchase_items (purchase_id, position);

-- A part or other material used on a ticket: a stocked catalog item or a one-off.
create table ticket_materials (
    id               bigint generated always as identity primary key,
    ticket_id        bigint not null references tickets(id) on delete cascade,
    client_id        bigint not null references clients(id) on delete cascade,
    product_id       bigint references products(id) on delete set null,
    description      text not null,
    quantity         numeric(12, 3) not null default 1 check (quantity > 0),
    unit_cost        numeric(12, 2),                    -- what it cost us; filled from the purchase when known
    unit_price       numeric(12, 2) not null default 0, -- what the client is billed
    tax_rate_id      bigint references tax_rates(id) on delete set null,
    billable         boolean not null default true,
    from_stock       boolean not null default false,    -- taken from stock rather than ordered
    status           text not null default 'requested' check (status in ('requested', 'ordered', 'received', 'used')),
    purchase_item_id bigint references purchase_items(id) on delete set null,
    invoice_id       bigint references invoices(id) on delete set null,
    notes            text,
    added_by         bigint references users(id) on delete set null,
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now()
);
create index ticket_materials_ticket_idx on ticket_materials (ticket_id);
create index ticket_materials_unbilled_idx on ticket_materials (client_id) where invoice_id is null and billable;

alter table purchase_items add constraint purchase_items_material_fk
    foreign key (ticket_material_id) references ticket_materials(id) on delete set null;

-- Time is billed per reply, so an open ticket can be billed for the work done so far.
alter table ticket_replies add column invoice_id bigint references invoices(id) on delete set null;
update ticket_replies r set invoice_id = t.invoice_id from tickets t where t.id = r.ticket_id and t.invoice_id is not null and r.minutes_worked > 0;
create index ticket_replies_unbilled_idx on ticket_replies (ticket_id) where invoice_id is null and minutes_worked > 0;
alter table tickets drop column invoice_id;

alter table invoice_items drop constraint invoice_items_kind_check;
alter table invoice_items add constraint invoice_items_kind_check check (kind in ('item', 'time', 'material'));
-- The ticket material a line bills, so removing the line puts the material back in the unbilled list.
alter table invoice_items add column material_id bigint references ticket_materials(id) on delete set null;

-- Per-client override of the terms text printed on invoices (null = the billing default).
alter table clients add column payment_terms text;

-- Automatic billing: on each cycle, sweep the client's unbilled time and materials into one invoice.
alter table clients
    add column auto_bill               text not null default 'off' check (auto_bill in ('off', 'daily', 'weekly', 'monthly', 'quarterly')),
    add column auto_bill_time          boolean not null default true,    -- include unbilled ticket time
    add column auto_bill_materials     boolean not null default true,    -- include unbilled materials
    add column auto_bill_resolved_only boolean not null default true,    -- only tickets that are resolved or closed
    add column auto_bill_send          boolean not null default false,   -- send the invoice (otherwise leave a draft to review)
    add column auto_bill_autopay       boolean not null default false,   -- charge the saved payment method when sent
    add column auto_bill_next          date,
    add column auto_bill_last          date;
