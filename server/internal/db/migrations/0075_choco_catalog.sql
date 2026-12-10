-- The Chocolatey packages technicians pick from when they install a package on a device or add one to a policy.
-- Administrators edit the list under Settings; the server fills it once with its built-in list. A removed package
-- stays as a hidden row, so it is not suggested even while it is found on devices.
create table choco_catalog (
	id bigserial primary key,
	package_id text not null,
	name text not null,
	category text,
	-- Names the program is listed under in Windows' installed apps, matched against device inventory. A trailing *
	-- matches every name that starts with the rest.
	installed_as text[] not null default '{}',
	hidden boolean not null default false,
	created_at timestamptz not null default now(),
	updated_at timestamptz not null default now()
);
create unique index choco_catalog_package_idx on choco_catalog (lower(package_id));

-- Which community repository package an installed program's name stands for (package_id null: none found). The server
-- looks names up in the background and checks them again after a while.
create table choco_name_matches (
	name text primary key,
	package_id text,
	title text,
	checked_at timestamptz not null default now()
);
