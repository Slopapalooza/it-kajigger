-- Configurations (docs/plans/configurations.md, docs/api/rmm.md "Configurations", docs/agent-protocol.md section 16):
-- Windows settings a technician defines once and policies apply.

create table configurations (
	id bigserial primary key,
	name text not null,
	description text not null default '',
	type text not null,
	-- Scope, as for library files: every client, or the clients in configuration_clients.
	all_clients boolean not null default false,
	device_class text not null default 'workstation' check (device_class in ('workstation', 'server', 'all')),
	-- The type's non-secret settings, validated and normalized by the server.
	settings jsonb not null default '{}'::jsonb,
	-- The type's secrets (a JSON object such as {"password": "..."}), sealed with the vault. Never returned.
	secrets_enc bytea,
	-- Rises whenever a secret changes, so agents know to ask for it again.
	secret_version integer not null default 0,
	-- Rises with every saved change to settings or secrets.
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

-- The newest revisions of each configuration's settings (secrets are never copied here).
create table configuration_revisions (
	configuration_id bigint not null references configurations(id) on delete cascade,
	revision integer not null,
	settings jsonb not null,
	secret_changed boolean not null default false,
	note text not null default '',
	changed_by bigint references users(id) on delete set null,
	changed_at timestamptz not null default now(),
	primary key (configuration_id, revision)
);

-- What each device's agent last reported per configuration (inventory section "configurations").
create table device_configurations (
	device_id bigint not null references devices(id) on delete cascade,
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
	primary key (device_id, configuration_id)
);

create index device_configurations_configuration on device_configurations (configuration_id);

alter table devices add column configurations_reported_at timestamptz;
