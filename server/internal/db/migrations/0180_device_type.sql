-- What a device is, for its icon (deviceTypeSQL in devices.go): the chassis the agent reports (laptop or desktop; agents
-- before 0.1.37 report none), and a technician's choice when the detected type is wrong.
alter table devices add column chassis text;
alter table devices add column type_override text check (type_override in ('laptop', 'desktop', 'server', 'vm'));
