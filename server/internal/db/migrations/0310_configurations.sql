-- Configurations (docs/plans/configurations.md, docs/api/rmm.md "Configurations", docs/agent-protocol.md section 16):
-- named bundles of Windows settings, like Group Policy Objects, that policies and device overrides apply. Each bundle
-- holds parts of different types (Wi-Fi networks, browser settings, taskbar, and the stage 2 and 3 types).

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
	-- A domain refused the join account's sign-in with this secret_version (agent protocol 16.19, 16.33): while it equals
	-- secret_version no device gets the password. Which device reported it, when, and the agent's detail.
	refused_secret_version integer,
	refused_device_id bigint references devices(id) on delete set null,
	refused_at timestamptz,
	refused_detail text not null default '',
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
	-- admin_password parts: the account and when it was last rotated and is next due (16.34). Never a password.
	rotation jsonb,
	-- When state last changed: the configuration alert opens after an hour of failed.
	state_since timestamptz not null default now(),
	updated_at timestamptz not null default now(),
	primary key (device_id, part_id)
);

create index device_configurations_configuration on device_configurations (configuration_id);

alter table devices add column configurations_reported_at timestamptz;

-- Local administrator passwords that admin_password parts rotate (agent protocol 16.21, 16.35), escrowed before the
-- agent sets them, sealed with the server master key. pending: escrowed, not yet confirmed; current: confirmed set;
-- unknown: the agent cannot tell whether it was set (shown next to current, "one of these works"); replaced: a later
-- rotation was set, kept 30 days (replaced_at) for devices restored from an older image. As with recovery_keys, a
-- password outlives the device record (device_id = null): a device deleted here may still be in use, and the escrowed
-- password may be the only one anyone knows. Its name, serial, and client are kept so it can still be found.
create table admin_passwords (
	id bigint generated always as identity primary key,
	device_id bigint references devices(id) on delete set null,
	client_id bigint references clients(id) on delete set null,
	device_name text not null,
	serial text,
	part_id bigint not null,                -- no foreign key: kept after the part is removed ("no longer rotated")
	configuration_id bigint references configurations(id) on delete set null,
	rotation_id uuid not null,
	account_name text not null,
	account_sid text not null,
	builtin boolean not null default false,
	password_enc bytea not null,
	state text not null check (state in ('pending', 'current', 'unknown', 'replaced')),
	escrowed_at timestamptz not null default now(),
	set_at timestamptz,
	replaced_at timestamptz,
	unique (device_id, rotation_id)
);

create index admin_passwords_device on admin_passwords (device_id, part_id, escrowed_at);
create index admin_passwords_client on admin_passwords (client_id);
