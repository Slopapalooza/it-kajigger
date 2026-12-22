-- The severity a Windows update counts as, everywhere it is counted: approvals, the Patch failed alert, reports, and
-- the pages. Microsoft leaves the rating blank on many updates, the monthly cumulative updates among them: a security
-- update without one counts as Important, a critical update as Critical. Third-party updates have no rating. The
-- column "severity" stays what Microsoft said. The database fills the column in, for the rows that exist too.
--
-- severityKey (internal/rmm/patch_categories.go) is the same rule for an update that is not stored yet;
-- TestRatedSeverityColumn compares the two.
alter table device_patches add column rated_severity text not null generated always as (
    case
        when kind = 'software' then 'unspecified'
        when severity in ('critical', 'important', 'moderate', 'low') then severity
        when replace(lower(category), '_', ' ') like any (array['%driver%', '%definition%', '%feature pack%', '%upgrade%']) then 'unspecified'
        when lower(category) like '%security%' then 'important'
        when lower(category) like '%critical%' then 'critical'
        else 'unspecified'
    end) stored;
