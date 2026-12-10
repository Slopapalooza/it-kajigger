-- Accounting sync: what was sent to QuickBooks Online, QuickBooks Desktop, or Xero, and what failed. Invoices,
-- payments, and the clients they need are pushed one way, from IT-Kajigger to the accounting system.
create table accounting_sync (
    provider         text not null check (provider in ('qbo', 'qbd', 'xero')),
    entity           text not null check (entity in ('client', 'invoice', 'payment')),
    local_id         bigint not null,
    status           text not null default 'synced' check (status in ('synced', 'failed', 'voided')),
    external_id      text,          -- QuickBooks Online Id, Xero ContactID/InvoiceID/PaymentID, QuickBooks Desktop ListID/TxnID
    external_number  text,          -- what the accounting system shows (invoice number, customer name)
    hash             text,          -- of what was sent, so only real changes are sent again
    local_updated_at timestamptz,   -- the record's updated_at when it was last checked
    error            text,
    warning          text,          -- for example a tax total the accounting system computed differently
    attempts         integer not null default 0,
    next_try_at      timestamptz,
    synced_at        timestamptz,
    updated_at       timestamptz not null default now(),
    primary key (provider, entity, local_id)
);
create index accounting_sync_failed on accounting_sync (provider, next_try_at) where status = 'failed';
