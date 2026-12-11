-- Deployment IDs: every client root and folder has a permanent GUID. An agent installed with one enrolls into that
-- client, and into that folder for a folder's ID (a client root's ID places the device by its class, as before).
-- They replace per-client enrollment tokens for installs (docs/agent-protocol.md section 1). The global root gets
-- one too, so the column needs no exception, but enrollment never accepts it.
alter table device_folders add column deploy_id uuid not null default gen_random_uuid();
create unique index device_folders_deploy_uq on device_folders (deploy_id);

-- Devices a technician removed. Their agents' automatic re-enrollment (after the server stops knowing their key) is
-- refused, so a removed device does not come back on its own; an explicit install enrolls it again and clears this.
create table removed_devices (
    client_id  bigint not null references clients(id) on delete cascade,
    machine_id text not null,
    hostname   text not null default '',
    removed_at timestamptz not null default now(),
    primary key (client_id, machine_id)
);
