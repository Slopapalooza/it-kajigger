-- A device can be a tablet: the agent reports it as its chassis (agent 0.1.47 and later), and a technician can choose it.
alter table devices drop constraint devices_type_override_check;
alter table devices add constraint devices_type_override_check check (type_override in ('laptop', 'desktop', 'tablet', 'server', 'vm'));
