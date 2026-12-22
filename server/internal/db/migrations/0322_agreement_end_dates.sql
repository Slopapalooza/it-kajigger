-- An ended agreement has an end date, and covers labor through that day (agreements.go sets it when an agreement is
-- ended without one). Agreements that were ended without a date kept covering labor: they get the day of their last
-- change, in the company's time zone. One that was ended before its start gets no date and covers nothing.
--
-- release_labor marks the ones with unbilled labor after their end that still counts as covered. The next coverage
-- run gives that labor to another agreement that covers it, or back to the unbilled list with bill_by_hand set: work of
-- the past is reviewed by a person and never put on an invoice by automatic billing. Nothing already invoiced changes.
alter table agreements add column release_labor boolean not null default false;
alter table time_entries add column bill_by_hand boolean not null default false;

with company as (
    select coalesce((select z.name from pg_timezone_names z
        where z.name = (select trim(s.value->>'timezone') from settings s where s.key = 'company')), 'UTC') as zone
), ended as (
    select a.id, c.zone, (a.updated_at at time zone c.zone)::date as last_day
    from agreements a cross join company c where a.status = 'ended' and a.ends_on is null
)
update agreements a set
    ends_on = case when a.starts_on <= e.last_day then e.last_day end,
    release_labor = exists (select 1 from time_entries t where t.agreement_id = a.id and t.invoice_id is null
        and (a.starts_on > e.last_day or t.started_at >= (e.last_day + 1)::timestamp at time zone e.zone))
from ended e where e.id = a.id;
