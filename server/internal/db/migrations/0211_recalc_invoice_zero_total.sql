-- An invoice with a zero or negative total (a $0 agreement period, a credit invoice) owes nothing once it is sent, so
-- it counts as paid instead of staying open, and overdue, for good. Drafts and void invoices keep their status.
create or replace function recalc_invoice(inv bigint) returns void language plpgsql as $$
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
            when paid >= tot then 'paid'
            when paid > 0 then 'partial'
            when status in ('paid', 'partial') then case when viewed_at is not null then 'viewed' else 'sent' end
            else status end,
        paid_at = case when status not in ('draft', 'void') and paid >= tot then coalesce(paid_at, now()) else null end
    where id = inv;
end $$;

-- Open invoices that owe nothing become paid now.
select recalc_invoice(id) from invoices where status in ('sent', 'viewed', 'partial') and total <= 0;
