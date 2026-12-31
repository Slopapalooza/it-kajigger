-- An acknowledged failure of a configuration can also be excused from compliance (docs/api/rmm.md "Compliance"): the
-- hashes of the excused reasons, each of them also in reasons. The note then says why.
alter table configuration_acknowledgments add column excused_reasons text[] not null default '{}';
