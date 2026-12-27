-- Failures of configurations that a technician acknowledged (docs/api/rmm.md "Configurations"): one row per part and
-- device. reasons holds a hash of each acknowledged reason, so a part that fails for another one shows as failed again.
create table configuration_acknowledgments (
	device_id bigint not null references devices(id) on delete cascade,
	part_id bigint not null,                -- no foreign key, as in device_configurations
	configuration_id bigint not null references configurations(id) on delete cascade,
	reasons text[] not null,
	note text not null default '',
	acknowledged_by bigint references users(id) on delete set null,
	acknowledged_at timestamptz not null default now(),
	primary key (device_id, part_id)
);

create index configuration_acknowledgments_configuration on configuration_acknowledgments (configuration_id);

-- The part failed only for acknowledged reasons: kept by the server after every report, for counts, alerts, and pilots.
alter table device_configurations add column acknowledged boolean not null default false;
