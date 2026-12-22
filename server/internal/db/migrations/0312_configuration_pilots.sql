-- Configurations: a pilot stage, report-only mode, and parts this server applies itself (BitLocker, agent protocol
-- 16.40). Compliance settings per device. docs/api/rmm.md "Configurations" and "Compliance".

alter table configurations
	-- apply: devices apply the settings; report: they only report what differs (agent protocol 16.38).
	add column mode text not null default 'apply' check (mode in ('apply', 'report')),
	-- pilot: only the pilot devices get the newest revision; the others keep the one in configuration_everyone_parts.
	add column rollout_stage text not null default 'all' check (rollout_stage in ('pilot', 'all')),
	-- The pilot devices: a share of all devices (always the same ones for a configuration), and the devices a group had
	-- when the pilot started (configuration_pilot_devices), so a group that filters on something that changes, such as
	-- online, does not move devices in and out.
	add column pilot_percent integer not null default 0 check (pilot_percent between 0 and 100),
	add column pilot_group_id bigint references device_groups(id) on delete set null,
	add column pilot_group_name text not null default '',
	-- Released to everyone this many hours after the pilot started, unless a pilot device failed. Null: by hand.
	add column pilot_release_hours integer check (pilot_release_hours between 1 and 720),
	add column pilot_started_at timestamptz,
	-- Why an automatic release waits ('' while nothing holds it).
	add column pilot_hold text not null default '',
	-- What the devices outside the pilot have: a revision and its mode. Null: they do not have the configuration yet.
	add column everyone_revision integer,
	add column everyone_mode text check (everyone_mode in ('apply', 'report'));

create table configuration_pilot_devices (
	configuration_id bigint not null references configurations(id) on delete cascade,
	device_id bigint not null references devices(id) on delete cascade,
	primary key (configuration_id, device_id)
);

-- While a pilot runs: the parts the other devices keep, with their secrets, as they were when it started.
create table configuration_everyone_parts (
	configuration_id bigint not null references configurations(id) on delete cascade,
	part_id bigint not null,
	position integer not null,
	type text not null,
	settings jsonb not null default '{}'::jsonb,
	secrets_enc bytea,
	secret_version integer not null default 0,
	refused_secret_version integer,
	primary key (configuration_id, part_id)
);

create index configuration_everyone_parts_part on configuration_everyone_parts (part_id);

alter table configuration_revisions add column mode text not null default 'apply';

alter table device_configurations
	-- The device was in the pilot when it last reported.
	add column pilot boolean not null default false,
	-- The mode the part was reported in.
	add column mode text not null default 'apply';

-- At most one bitlocker_resume job per device at a time.
create unique index jobs_one_bitlocker_resume on jobs (device_id)
	where kind = 'bitlocker_resume' and status in ('queued', 'sent', 'running');

-- A device a technician excused from one compliance check, and why.
create table compliance_exceptions (
	device_id bigint not null references devices(id) on delete cascade,
	check_id text not null,
	reason text not null,
	-- The last day it counts. Null: until it is removed.
	until date,
	created_by bigint references users(id) on delete set null,
	created_at timestamptz not null default now(),
	primary key (device_id, check_id)
);
