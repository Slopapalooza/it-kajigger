-- Accounting mapping: a cached copy of the accounting system's chart of accounts, customers, vendors, items, and
-- tax codes (for the mapping and matching screens), links between clients/vendors and their accounting records
-- (link, create new, or skip), payables sync (vendors, purchases as bills, bill payments), card surcharges, and
-- Stripe payouts.

create table accounting_catalog (
    provider           text not null check (provider in ('qbo', 'qbd', 'xero')),
    kind               text not null check (kind in ('account', 'item', 'tax_code', 'customer', 'vendor', 'contact')),
    external_id        text not null,   -- QuickBooks Online Id, QuickBooks Desktop ListID, Xero AccountID/ItemID/ContactID/TaxType
    name               text not null,
    code               text,            -- Xero account and item codes, QuickBooks account numbers
    type               text,            -- account type (Income, Bank, Credit Card...), item type (Service, Inventory...)
    detail             text,            -- account subtype, Xero bank account type
    email              text,
    tax_id             text,            -- as the accounting system returns it (QuickBooks Online masks vendor tax IDs)
    account_id         text,            -- items: the income account a sale posts to
    expense_account_id text,            -- items: the expense or cost account
    parent             text,            -- QuickBooks sub-customers and sub-accounts: the parent's name
    fetched_at         timestamptz not null default now(),
    primary key (provider, kind, external_id)
);
create index accounting_catalog_name on accounting_catalog (provider, kind, lower(name));

-- Xero contacts are customers, suppliers, or both, so they are kept once as 'contact'.
alter table accounting_sync drop constraint accounting_sync_entity_check;
alter table accounting_sync add constraint accounting_sync_entity_check
    check (entity in ('client', 'invoice', 'payment', 'surcharge', 'vendor', 'purchase', 'purchase_payment', 'payout'));
-- skipped: a client or vendor (and its records) is never sent. create: make a new customer or vendor even though
-- a similar one exists.
alter table accounting_sync drop constraint accounting_sync_status_check;
alter table accounting_sync add constraint accounting_sync_status_check
    check (status in ('synced', 'failed', 'voided', 'skipped', 'create'));
alter table accounting_sync
    add column missing    text,   -- what blocks a failed record: a mapping key ("income.labor") or "link:client:12"
    add column matched_by text;   -- clients and vendors: auto (exact match), accepted (Link exact matches), manual, created
create index accounting_sync_missing on accounting_sync (provider, missing) where missing is not null;

-- Tax IDs (EIN, VAT, ABN...) help match clients and vendors to the accounting system's records.
alter table clients add column tax_id text;
alter table vendors add column tax_id text;

-- Stripe payouts read from Stripe, to be recorded as a transfer from the clearing account(s) to the bank, less fees.
create table accounting_payouts (
    id               bigint generated always as identity primary key,
    stripe_payout_id text not null unique,
    arrival_date     date not null,
    currency         text not null,
    amount           numeric(12, 2) not null,   -- what reached the bank
    -- [{"bucket": "card"|"ach", "gross": 1234, "fee": 56}] in cents: what the payout is made of
    parts            jsonb not null default '[]',
    created_at       timestamptz not null default now()
);
