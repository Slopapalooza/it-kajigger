-- QuickBooks Desktop: when an add request goes out, its record is marked in flight until QuickBooks answers. A record
-- still marked after its answer was lost is looked up in QuickBooks (or held for a person to check) instead of being
-- added a second time.
alter table accounting_sync add column sending_at timestamptz;
