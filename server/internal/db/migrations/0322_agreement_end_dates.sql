-- An ended agreement has an end date, and covers labor through that day (agreements.go sets it when an agreement is
-- ended). Agreements that were ended without a date kept covering labor. They get the earliest day the data supports, in
-- the company's time zone:
--
--   * the day of their last change, because ending the agreement was a change;
--   * the day before the next invoice was due, if that is earlier. An active agreement is billed on that day, so one
--     that was not billed was no longer active. This holds for agreements with lines; one without lines is never billed.
--
-- One whose earliest day is before its start never ran (it was ended before it started, or was a draft that was never
-- billed): it gets no date and covers nothing. Each of these agreements gets an activity with the date and the reason, so
-- it can be checked. Ended agreements that have a date keep it.
--
-- release_labor marks ended agreements with unbilled labor after their end that still counts as covered. The next
-- coverage run takes that labor off them and sets bill_by_hand: work of the past is reviewed by a person and never put
-- on an invoice by automatic billing. Nothing already invoiced changes.
alter table agreements add column release_labor boolean not null default false;
alter table time_entries add column bill_by_hand boolean not null default false;

with company as (
    select coalesce((select z.name from pg_timezone_names z
        where z.name = (select trim(s.value->>'timezone') from settings s where s.key = 'company')), 'UTC') as zone
), known as (
    select a.id, a.client_id, a.name, a.covers_time, a.starts_on, (a.updated_at at time zone c.zone)::date as changed,
        coalesce(a.next_bill_on, a.starts_on) as next_bill,
        -- A billed agreement ran. When its next invoice was moved to its start or earlier, that date says nothing.
        case when a.last_billed_on is not null then a.next_bill_on > a.starts_on
            else exists (select 1 from agreement_items i where i.agreement_id = a.id) end as next_bill_counts
    from agreements a cross join company c where a.status = 'ended' and a.ends_on is null
), dated as (
    select k.*, least(k.changed, case when k.next_bill_counts then k.next_bill - 1 end) as last_day from known k
), changes as (
    update agreements a set ends_on = d.last_day from dated d where d.id = a.id and d.starts_on <= d.last_day
)
insert into activities (client_id, kind, severity, message)
select d.client_id, 'billing.agreement_end_date', case when d.covers_time then 'warning' else 'info' end,
    'The agreement ' || d.name || case
        when d.changed < d.starts_on then ' was ended before it started, so it has no end date and covers no labor.'
        when d.last_day < d.starts_on then ' was ended, and no invoice was ever made although the first one was due on ' || to_char(d.next_bill, 'FMMonth FMDD, YYYY')
            || '. It counts as one that never ran: it has no end date and covers no labor.'
        else ' was ended without an end date' || case when d.covers_time then ' and kept covering labor' else '' end
            || '. It now ends on ' || to_char(d.last_day, 'FMMonth FMDD, YYYY') || case
                when d.last_day = d.changed then ', the day of its last change.'
                else ', the day before its next invoice was due, because that invoice was never made.' end
    end || ' If that is wrong, enter the day it really ended under Billing > Agreements.'
from dated d order by d.id;

update agreements a set release_labor = true
from (select coalesce((select z.name from pg_timezone_names z
    where z.name = (select trim(s.value->>'timezone') from settings s where s.key = 'company')), 'UTC') as zone) c
where a.status = 'ended' and exists (select 1 from time_entries t where t.agreement_id = a.id and t.invoice_id is null
    and (a.ends_on is null or t.started_at >= (a.ends_on + 1)::timestamp at time zone c.zone));
