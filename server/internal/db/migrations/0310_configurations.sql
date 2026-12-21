-- Configurations (docs/plans/configurations.md, docs/api/rmm.md "Configurations", docs/agent-protocol.md section 16):
-- named bundles of Windows settings, like Group Policy Objects, that policies and device overrides apply. Each bundle
-- holds parts of different types (Wi-Fi networks, browser settings, taskbar).

create table configurations (
	id bigserial primary key,
	name text not null,
	description text not null default '',
	-- Scope, as for library files: every client, or the clients in configuration_clients.
	all_clients boolean not null default false,
	device_class text not null default 'workstation' check (device_class in ('workstation', 'server', 'all')),
	-- Rises with every saved change to the parts (settings, secrets, parts added, removed, or moved).
	revision integer not null default 1,
	created_by bigint references users(id) on delete set null,
	updated_by bigint references users(id) on delete set null,
	created_at timestamptz not null default now(),
	updated_at timestamptz not null default now()
);

create unique index configurations_name_key on configurations (lower(name));

create table configuration_clients (
	configuration_id bigint not null references configurations(id) on delete cascade,
	client_id bigint not null references clients(id) on delete cascade,
	primary key (configuration_id, client_id)
);

create index configuration_clients_client on configuration_clients (client_id);

-- The parts of a bundle. A part's id is what agents key their records by, so it stays the same across edits and is
-- never reused (a removed part's id is gone for good).
create table configuration_parts (
	id bigserial primary key,
	configuration_id bigint not null references configurations(id) on delete cascade,
	position integer not null,
	type text not null,
	-- The type's non-secret settings, validated and normalized by the server.
	settings jsonb not null default '{}'::jsonb,
	-- The type's secrets (a JSON object such as {"password": "..."}), sealed with the vault. Never returned.
	secrets_enc bytea,
	-- Rises whenever the part's secrets change, so agents know to ask for them again.
	secret_version integer not null default 0,
	created_at timestamptz not null default now(),
	updated_at timestamptz not null default now()
);

create index configuration_parts_configuration on configuration_parts (configuration_id, position);

-- The newest revisions of each bundle's parts: [{ id, type, settings, secret_changed }] (secrets are never copied here).
create table configuration_revisions (
	configuration_id bigint not null references configurations(id) on delete cascade,
	revision integer not null,
	parts jsonb not null,
	note text not null default '',
	changed_by bigint references users(id) on delete set null,
	changed_at timestamptz not null default now(),
	primary key (configuration_id, revision)
);

-- What each device's agent last reported per part (inventory section "configurations"). part_id has no foreign key:
-- an agent still reports a removed part while it undoes it.
create table device_configurations (
	device_id bigint not null references devices(id) on delete cascade,
	part_id bigint not null,
	configuration_id bigint not null references configurations(id) on delete cascade,
	revision integer not null default 0,
	type text not null default '',
	state text not null,
	detail text not null default '',
	warnings jsonb not null default '[]'::jsonb,
	keys jsonb not null default '[]'::jsonb,
	users jsonb not null default '[]'::jsonb,
	applied_at timestamptz,
	checked_at timestamptz,
	drift_corrections integer not null default 0,
	last_drift_at timestamptz,
	-- When state last changed: the configuration alert opens after an hour of failed.
	state_since timestamptz not null default now(),
	updated_at timestamptz not null default now(),
	primary key (device_id, part_id)
);

create index device_configurations_configuration on device_configurations (configuration_id);

alter table devices add column configurations_reported_at timestamptz;
