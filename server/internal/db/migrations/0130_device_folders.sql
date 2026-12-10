-- Device folders with layered policies (docs/api/rmm.md, "Device folders").
--
-- One global root above all clients, one root per client, and folders nested under each client root. Every level has
-- an ordered list of policies. A device sits in one folder of its client. Its effective policy merges, weakest first:
-- the global root, its client root, each folder down to its own, then the device's overrides. Within one level the
-- policy listed first wins. "Replace inherited policies" on a level ignores the levels above it for every device that
-- gets at least one policy from that level.
--
-- This replaces the one-policy-per-device model (devices.policy_id, then client_policies, then the global default);
-- the data below migrates it so every device keeps exactly the same effective policy.

create table device_folders (
    id                bigint generated always as identity primary key,
    client_id         bigint references clients(id) on delete cascade,     -- null only for the global root
    parent_id         bigint references device_folders(id) on delete cascade,
    kind              text not null check (kind in ('global', 'client', 'folder')),
    name              text not null default '',
    position          integer not null default 0,                         -- order among siblings
    replace_inherited boolean not null default false,
    -- New devices of these classes land in the deepest folder that lists their class (docs/api/rmm.md).
    auto_classes      text[] not null default '{}',
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now(),
    check ((kind = 'global') = (client_id is null)),
    check ((kind = 'folder') = (parent_id is not null)),
    check (kind = 'folder' or auto_classes = '{}'),
    check (kind <> 'folder' or btrim(name) <> ''),
    unique (client_id, id)
);
create unique index device_folders_global_uq on device_folders ((true)) where kind = 'global';
create unique index device_folders_client_root_uq on device_folders (client_id) where kind = 'client';
create unique index device_folders_name_uq on device_folders (parent_id, lower(name)) where kind = 'folder';
create index device_folders_client_idx on device_folders (client_id);

-- The ordered policies of one level (position 0 is the top, the strongest).
create table folder_policies (
    folder_id bigint not null references device_folders(id) on delete cascade,
    policy_id bigint not null references policies(id) on delete cascade,
    position  integer not null default 0,
    primary key (folder_id, policy_id)
);
create index folder_policies_policy_idx on folder_policies (policy_id);

-- The default folder structure new clients get (Settings > Device folders). Template folders hang under the client root.
create table folder_template (
    id                bigint generated always as identity primary key,
    parent_id         bigint references folder_template(id) on delete cascade,
    name              text not null check (btrim(name) <> ''),
    position          integer not null default 0,
    replace_inherited boolean not null default false,
    auto_classes      text[] not null default '{}',
    created_at        timestamptz not null default now()
);
create unique index folder_template_name_uq on folder_template (coalesce(parent_id, 0), lower(name));

create table folder_template_policies (
    template_id bigint not null references folder_template(id) on delete cascade,
    policy_id   bigint not null references policies(id) on delete cascade,
    position    integer not null default 0,
    primary key (template_id, policy_id)
);
create index folder_template_policies_policy_idx on folder_template_policies (policy_id);

-- A policy for "all" applies to every device class.
alter table policies drop constraint policies_device_class_check;
alter table policies add constraint policies_device_class_check
    check (device_class in ('all', 'windows_workstation', 'windows_server', 'linux', 'macos'));

-- apply_folder_template gives a client its root and every template folder it does not have yet (matched by name under
-- the same parent). A folder it creates gets the template's settings and policies; existing folders are left alone.
-- Returns how many folders it created.
create function apply_folder_template(p_client bigint) returns integer language plpgsql as $$
declare
    root    bigint;
    t       record;
    parent  bigint;
    fid     bigint;
    ids     jsonb := '{}';
    created integer := 0;
begin
    insert into device_folders (client_id, kind) values (p_client, 'client')
        on conflict (client_id) where kind = 'client' do nothing;
    select id into root from device_folders where client_id = p_client and kind = 'client';
    for t in
        with recursive tt as (
            select ft.*, 0 as depth from folder_template ft where ft.parent_id is null
            union all
            select ft.*, tt.depth + 1 from folder_template ft join tt on ft.parent_id = tt.id where tt.depth < 20
        ) select * from tt order by depth, position, id
    loop
        parent := case when t.parent_id is null then root else (ids ->> t.parent_id::text)::bigint end;
        continue when parent is null;
        fid := null;
        select id into fid from device_folders where parent_id = parent and kind = 'folder' and lower(name) = lower(t.name);
        if fid is null then
            insert into device_folders (client_id, parent_id, kind, name, position, replace_inherited, auto_classes)
                values (p_client, parent, 'folder', t.name, t.position, t.replace_inherited, t.auto_classes)
                returning id into fid;
            insert into folder_policies (folder_id, policy_id, position)
                select fid, tp.policy_id, tp.position from folder_template_policies tp where tp.template_id = t.id;
            created := created + 1;
        end if;
        ids := ids || jsonb_build_object(t.id::text, fid);
    end loop;
    return created;
end $$;

-- Every new client gets its root and the default structure, however it was created (the API, a NetBox import).
create function clients_folder_template() returns trigger language plpgsql as $$
begin
    perform apply_folder_template(new.id);
    return null;
end $$;
create trigger clients_folder_template after insert on clients for each row execute function clients_folder_template();

-- Devices: the folder they sit in (null counts as their client root). The folder must belong to the device's client.
alter table devices add column folder_id bigint;
alter table devices add constraint devices_folder_fk foreign key (client_id, folder_id)
    references device_folders (client_id, id) on delete set null (folder_id);
create index devices_folder_idx on devices (folder_id);

-- Enrollment tokens: the folder new devices go into (replaces the token's policy).
alter table enrollment_tokens add column folder_id bigint;
alter table enrollment_tokens add constraint enrollment_tokens_folder_fk foreign key (client_id, folder_id)
    references device_folders (client_id, id) on delete set null (folder_id);

-- ---------------------------------------------------------------- data

-- The global root holds the old global defaults (one per device class, so their order never matters).
insert into device_folders (kind) values ('global');
insert into folder_policies (folder_id, policy_id, position)
select (select id from device_folders where kind = 'global'), p.id,
       (array_position(array['windows_workstation', 'windows_server', 'linux', 'macos'], p.device_class))
from policies p where p.is_default;

-- Every client gets a root (archived ones too, so restoring one needs nothing).
insert into device_folders (client_id, kind) select id, 'client' from clients;

-- Client defaults go on the client's root. "Replace inherited" keeps the old rule that a client default replaces the
-- global default outright instead of merging over it; for classes without a client default the global one still applies.
insert into folder_policies (folder_id, policy_id, position)
select f.id, cp.policy_id,
       array_position(array['windows_workstation', 'windows_server', 'linux', 'macos'], cp.device_class)
from client_policies cp join device_folders f on f.client_id = cp.client_id and f.kind = 'client';
update device_folders f set replace_inherited = true
where f.kind = 'client' and exists (select 1 from folder_policies fp where fp.folder_id = f.id);

-- A device (or enrollment token) with its own policy moves into a folder named after that policy, which replaces
-- everything above it, as the device's own policy did.
insert into device_folders (client_id, parent_id, kind, name, position, replace_inherited)
select s.client_id, r.id, 'folder', p.name, 100 + row_number() over (partition by s.client_id order by lower(p.name)), true
from (select client_id, policy_id from devices where policy_id is not null
      union select client_id, policy_id from enrollment_tokens where policy_id is not null) s
join policies p on p.id = s.policy_id
join device_folders r on r.client_id = s.client_id and r.kind = 'client';
insert into folder_policies (folder_id, policy_id, position)
select f.id, p.id, 0
from device_folders f join device_folders r on r.id = f.parent_id and r.kind = 'client'
join policies p on p.name = f.name
where f.kind = 'folder';

update devices d set folder_id = coalesce(
    (select f.id from device_folders f join folder_policies fp on fp.folder_id = f.id
        where f.client_id = d.client_id and f.kind = 'folder' and fp.policy_id = d.policy_id),
    (select r.id from device_folders r where r.client_id = d.client_id and r.kind = 'client'));
update enrollment_tokens t set folder_id =
    (select f.id from device_folders f join folder_policies fp on fp.folder_id = f.id
        where f.client_id = t.client_id and f.kind = 'folder' and fp.policy_id = t.policy_id)
where t.policy_id is not null;

-- The old assignment model is gone.
alter table devices drop column policy_id;
alter table enrollment_tokens drop column policy_id;
drop table client_policies;
drop index policies_default_uq;
alter table policies drop column is_default;
