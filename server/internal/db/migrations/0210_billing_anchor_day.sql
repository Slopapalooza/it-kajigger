-- Recurring invoices and automatic billing keep the day of the month they were set up on, so a schedule on the
-- 31st runs on the last day of shorter months and comes back to the 31st (it used to roll into the next month and
-- stay on the 3rd). Existing schedules keep the day they are on now. Agreements use the day of their start date.
alter table recurring_invoices add column anchor_day smallint check (anchor_day between 1 and 31);
update recurring_invoices set anchor_day = extract(day from next_run);

alter table clients add column auto_bill_anchor_day smallint check (auto_bill_anchor_day between 1 and 31);
update clients set auto_bill_anchor_day = extract(day from auto_bill_next) where auto_bill_next is not null;
